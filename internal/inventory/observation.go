// Package inventory contains computations over resource observations.
package inventory

import (
	"fmt"
	"strings"

	"switchyard/internal/domain"
)

// AssessObservation decides whether a verified, full observation may advance
// the watermark for a node. current and watermarkRevision must come from a
// trusted consistent read: a nil current with revision zero means confirmed
// absence, not a read failure or cache miss. A non-nil watermark requires its
// nonzero authority revision. verifiedCurrent is the independently verified
// current boot and its authority revision; nil means no trustworthy current
// boot is known. It is not derived from this observation. The boot authority
// must persist monotonic generations, reject reuse or impersonation of past
// boot identities, and prevent rollback after recovery. The caller must
// authenticate the observation's boot/generation and verify its content
// before setting ContentVerified.
//
// This function does not authenticate nodes, verify hashes, track generations,
// persist snapshots or provide concurrency control. In one transaction the
// caller must compare BOTH returned preconditions against the authoritative
// boot revision and watermark revision, and atomically commit Next and its
// corresponding snapshot. On either mismatch, it must consistently re-read
// both states and reassess. These requirements are not implemented here.
func AssessObservation(current *domain.ObservationWatermark, watermarkRevision uint64, verifiedCurrent *domain.VerifiedObservationBoot, observation domain.ObservationHeader) (domain.ObservationAssessment, error) {
	if (current == nil) != (watermarkRevision == 0) {
		return domain.ObservationAssessment{}, fmt.Errorf("watermark and revision must both be present or both be absent")
	}
	if err := validateBoot(observation.Boot); err != nil {
		return domain.ObservationAssessment{}, fmt.Errorf("observation boot: %w", err)
	}
	if strings.TrimSpace(observation.SnapshotHash) == "" || observation.ObservedAt.IsZero() || strings.TrimSpace(observation.Source) == "" {
		return domain.ObservationAssessment{}, fmt.Errorf("observation requires snapshot hash, observed time and source")
	}
	if current != nil {
		if err := validateBoot(current.Boot); err != nil || strings.TrimSpace(current.SnapshotHash) == "" {
			return domain.ObservationAssessment{}, fmt.Errorf("invalid current observation watermark")
		}
		if !sameNode(current.Boot, observation.Boot) {
			return domain.ObservationAssessment{}, fmt.Errorf("observation and watermark have different tenant or node")
		}
	}
	if verifiedCurrent == nil {
		return result(domain.ObservationResyncRequired), nil
	}
	if err := validateBoot(verifiedCurrent.Boot); err != nil {
		return domain.ObservationAssessment{}, fmt.Errorf("verified current boot: %w", err)
	}
	if verifiedCurrent.Revision == 0 {
		return domain.ObservationAssessment{}, fmt.Errorf("verified current boot requires a nonzero authority revision")
	}
	if !sameNode(verifiedCurrent.Boot, observation.Boot) {
		return domain.ObservationAssessment{}, fmt.Errorf("observation and verified boot have different tenant or node")
	}
	// A generation lower than the committed watermark cannot establish which
	// boot is current. Do not accept any observation based on that authority.
	if current != nil && verifiedCurrent.Boot.Generation < current.Boot.Generation {
		return result(domain.ObservationResyncRequired), nil
	}
	if current != nil && verifiedCurrent.Boot.Generation == current.Boot.Generation && verifiedCurrent.Boot.BootID != current.Boot.BootID {
		return result(domain.ObservationConflict), nil
	}
	if current != nil && verifiedCurrent.Boot.Generation > current.Boot.Generation && verifiedCurrent.Boot.BootID == current.Boot.BootID {
		return result(domain.ObservationConflict), nil
	}
	if observation.Boot.Generation < verifiedCurrent.Boot.Generation {
		return result(domain.ObservationStale), nil
	}
	if observation.Boot.Generation > verifiedCurrent.Boot.Generation {
		return result(domain.ObservationResyncRequired), nil
	}
	if observation.Boot.BootID != verifiedCurrent.Boot.BootID {
		return result(domain.ObservationConflict), nil
	}
	if !observation.FullSnapshot || !observation.ContentVerified {
		return result(domain.ObservationResyncRequired), nil
	}
	if current != nil && observation.Boot.Generation == current.Boot.Generation {
		switch {
		case observation.Sequence < current.Sequence:
			return result(domain.ObservationStale), nil
		case observation.Sequence == current.Sequence && observation.SnapshotHash == current.SnapshotHash:
			return result(domain.ObservationDuplicate), nil
		case observation.Sequence == current.Sequence:
			return result(domain.ObservationConflict), nil
		}
	}
	return domain.ObservationAssessment{
		Disposition: domain.ObservationAccept,
		Next: &domain.ObservationWatermark{
			Boot: observation.Boot, Sequence: observation.Sequence, SnapshotHash: observation.SnapshotHash,
		},
		Preconditions: &domain.ObservationPreconditions{BootRevision: verifiedCurrent.Revision, WatermarkRevision: watermarkRevision},
	}, nil
}

func result(disposition domain.ObservationDisposition) domain.ObservationAssessment {
	return domain.ObservationAssessment{Disposition: disposition}
}

func sameNode(a, b domain.ObservationBoot) bool {
	return a.TenantID == b.TenantID && a.NodeID == b.NodeID
}

func validateBoot(boot domain.ObservationBoot) error {
	if strings.TrimSpace(boot.TenantID) == "" || strings.TrimSpace(boot.NodeID) == "" || strings.TrimSpace(boot.BootID) == "" || boot.Generation == 0 {
		return fmt.Errorf("tenant, node, boot and nonzero generation are required")
	}
	return nil
}
