//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/telemetry/pfstage"
)

const routeStageJournalLimit = 256 << 10

type routeStageMeasurement struct {
	SchemaVersion     string                  `json:"schemaVersion"`
	Permit            domain.RouteStagePermit `json:"permit"`
	ObservedAt        string                  `json:"observedAt"`
	ObservationDigest string                  `json:"observationSha256"`
}

type readOnlyRouteStageJournal struct {
	Measurement routeStageMeasurement          `json:"measurement"`
	Proof       domain.SignedRouteStageReceipt `json:"proof"`
}

type readOnlyRouteStageFormat struct {
	filePrefix string
	version    string
}

func readOnlyStageFormat(stage domain.NativeStage) (readOnlyRouteStageFormat, bool) {
	switch stage {
	case domain.PrepareReturn:
		return readOnlyRouteStageFormat{"route-return-", "switchyard.route-stage-return-checkpoint.v2"}, true
	case domain.PrepareEgress:
		return readOnlyRouteStageFormat{"route-egress-", "switchyard.route-stage-egress-checkpoint.v2"}, true
	case domain.ProtectIngress:
		return readOnlyRouteStageFormat{"route-protect-", "switchyard.route-stage-ingress-checkpoint.v2"}, true
	default:
		return readOnlyRouteStageFormat{}, false
	}
}

// PrepareRouteReturn measures the existing return path without authorizing
// changes to routes or filters. Exact replay uses the fsynced signed result.
func PrepareRouteReturn(ctx context.Context, journalPath string, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageReceipt, error) {
	return prepareReadOnlyRouteStage(ctx, journalPath, domain.PrepareReturn, permit, key, authorize, observe)
}

func prepareReadOnlyRouteStage(ctx context.Context, journalPath string, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageReceipt, error) {
	return prepareRouteStage(ctx, journalPath, stage, permit, key, authorize, observe, nil)
}

func prepareRouteStage(ctx context.Context, journalPath string, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
	provision func(context.Context, *nodeJournal, compiler.StagedRouteNodeArtifact) error,
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	format, supported := readOnlyStageFormat(stage)
	if ctx == nil || authorize == nil || observe == nil || len(key) != ed25519.PrivateKeySize ||
		!permit.Valid() || !supported || permit.Target.Stage != stage {
		return empty, domain.ErrRouteStagePermit
	}
	journal, err := openRouteNodeJournal(journalPath, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	file := routeStageJournalFile(format.filePrefix, permit.Target.StepID, permit.Assignment.Fence)
	previous, found, err := readOnlyStageJournal(journal, file, permit.Target.Scope, key)
	if err != nil {
		return empty, err
	}
	replay := found && previous.Measurement.Permit.Equal(permit)
	now := time.Now()
	if found {
		old := previous.Measurement.Permit
		expiry, _ := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
		if replay && !now.Before(expiry) {
			// The receiver may acknowledge only previously recorded history.
			return previous.Proof, nil
		}
		if !replay && (old.Target != permit.Target || old.Assignment != permit.Assignment || old.AttemptFence >= permit.AttemptFence) {
			return empty, domain.ErrRouteStagePermit
		}
	}
	measurer := observe
	if provision != nil && !replay {
		measurer = func(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, error) {
			if err := provision(ctx, journal, artifact); err != nil {
				return "", err
			}
			return observe(ctx, artifact)
		}
	}
	observed, at, err := measureAuthorizedStage(ctx, permit, now, authorize, measurer)
	if err != nil {
		return empty, err
	}
	if !permit.ValidAt(time.Now()) {
		return empty, domain.ErrRouteStagePermit
	}
	if replay {
		if observed != previous.Measurement.ObservationDigest {
			return empty, domain.ErrRouteStageObservation
		}
		return previous.Proof, nil
	}
	defer pfstage.Step(ctx, pfstage.PrepareReceipt)()
	measurement := routeStageMeasurement{SchemaVersion: format.version,
		Permit: permit, ObservedAt: at.Format(time.RFC3339Nano), ObservationDigest: observed}
	digest, err := routeStageMeasurementDigest(measurement)
	if err != nil {
		return empty, err
	}
	signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: measurement.ObservedAt, ObservationDigest: observed, JournalDigest: digest}, key)
	if err != nil {
		return empty, err
	}
	if err := journal.writeRecord(file, routeStageJournalLimit, readOnlyRouteStageJournal{Measurement: measurement, Proof: signed}); err != nil {
		return empty, err
	}
	return signed, nil
}

// RefreshRouteReturn remeasures the confirmed program under the same local
// lock. The authority must first validate the exact previously recorded proof.
func RefreshRouteReturn(ctx context.Context, journalPath string, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageObservation, error) {
	return refreshReadOnlyRouteStage(ctx, journalPath, domain.PrepareReturn, permit, key, authorize, observe)
}

func refreshReadOnlyRouteStage(ctx context.Context, journalPath string, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageObservation, error) {
	if observe == nil {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return refreshRouteStage(ctx, journalPath, stage, permit, key, authorize,
		func(ctx context.Context, _ *nodeJournal, artifact compiler.StagedRouteNodeArtifact) (string, error) {
			return observe(ctx, artifact)
		})
}

func refreshRouteStage(ctx context.Context, journalPath string, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
	observe func(context.Context, *nodeJournal, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageObservation, error) {
	if observe == nil {
		return domain.SignedRouteStageObservation{}, domain.ErrRouteStageObservation
	}
	return refreshRouteStageAt(ctx, journalPath, stage, permit, key, authorize,
		func(ctx context.Context, journal *nodeJournal, artifact compiler.StagedRouteNodeArtifact) (string, time.Time, error) {
			digest, err := observe(ctx, journal, artifact)
			return digest, time.Now().UTC(), err
		})
}

func refreshRouteStageAt(ctx context.Context, journalPath string, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
	observe func(context.Context, *nodeJournal, compiler.StagedRouteNodeArtifact) (string, time.Time, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	_, supported := readOnlyStageFormat(stage)
	if ctx == nil || authorize == nil || observe == nil || len(key) != ed25519.PrivateKeySize ||
		!permit.Valid() || !supported || permit.Target.Stage != stage {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openRouteNodeJournal(journalPath, permit.Assignment, key)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	return refreshRouteStageWithJournal(ctx, journal, stage, permit, key, authorize, observe)
}

// refreshRouteStageWithJournal finalizes one stage on an already open journal
// handle. The readiness burst shares a single handle across its concurrent
// stages because the journal directory lock is exclusive per open.
func refreshRouteStageWithJournal(ctx context.Context, journal *nodeJournal, stage domain.NativeStage, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error),
	observe func(context.Context, *nodeJournal, compiler.StagedRouteNodeArtifact) (string, time.Time, error),
) (domain.SignedRouteStageObservation, error) {
	var empty domain.SignedRouteStageObservation
	format, supported := readOnlyStageFormat(stage)
	if ctx == nil || authorize == nil || observe == nil || len(key) != ed25519.PrivateKeySize ||
		!permit.Valid() || !supported || permit.Target.Stage != stage {
		return empty, domain.ErrRouteStageObservation
	}
	previous, found, err := readOnlyStageJournal(journal, routeStageJournalFile(format.filePrefix, permit.Target.StepID, permit.Assignment.Fence), permit.Target.Scope, key)
	if err != nil {
		return empty, err
	}
	if !found || !previous.Measurement.Permit.Equal(permit) {
		return empty, domain.ErrRouteStageObservation
	}
	at, _ := time.Parse(time.RFC3339Nano, previous.Measurement.ObservedAt)
	observed, measuredAt, err := measureAuthorizedStageAt(ctx, permit, at, func(ctx context.Context) ([]byte, error) {
		return authorize(ctx, previous.Proof)
	}, func(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, time.Time, error) {
		return observe(ctx, journal, artifact)
	})
	if err != nil {
		return empty, err
	}
	digest, err := previous.Proof.Digest()
	sample := domain.RouteStageObservation{SchemaVersion: domain.RouteStageObservationVersion, Target: permit.Target,
		OperationID: permit.OperationID, ReceiptDigest: digest, ObservationDigest: observed, ObservedAt: measuredAt.Format(time.RFC3339Nano)}
	if err != nil || !sample.Matches(previous.Proof) {
		return empty, domain.ErrRouteStageObservation
	}
	return domain.SignRouteStageObservation(sample, key)
}

func readOnlyStageJournal(journal *nodeJournal, file string, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (readOnlyRouteStageJournal, bool, error) {
	var record readOnlyRouteStageJournal
	found, err := journal.readRecord(file, routeStageJournalLimit, &record)
	if err != nil || !found {
		return record, found, err
	}
	signer := domain.NodeRecoverySigner{Scope: scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if record.Proof.Verify(record.Measurement.Permit, signer) != nil || !record.valid() {
		return readOnlyRouteStageJournal{}, false, ErrJournal
	}
	return record, true, nil
}

func measureAuthorizedStage(ctx context.Context, permit domain.RouteStagePermit, verifiedAt time.Time,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (string, time.Time, error) {
	return measureAuthorizedStageAt(ctx, permit, verifiedAt, authorize,
		func(ctx context.Context, artifact compiler.StagedRouteNodeArtifact) (string, time.Time, error) {
			digest, err := observe(ctx, artifact)
			return digest, time.Now().UTC(), err
		})
}

func measureAuthorizedStageAt(ctx context.Context, permit domain.RouteStagePermit, verifiedAt time.Time,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, time.Time, error),
) (string, time.Time, error) {
	claimed, err := authorize(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	artifact, _, err := compiler.VerifyAssignedStagedRoutePermit(claimed, permit, verifiedAt)
	if err != nil {
		return "", time.Time{}, err
	}
	observed, at, err := observe(ctx, artifact)
	if err != nil {
		return "", time.Time{}, err
	}
	current, err := authorize(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if !bytes.Equal(claimed, current) {
		return "", time.Time{}, domain.ErrRouteStagePermit
	}
	return observed, at, nil
}

func (r readOnlyRouteStageJournal) valid() bool {
	receipt := r.Proof.Receipt
	digest, err := routeStageMeasurementDigest(r.Measurement)
	return err == nil && digest == receipt.JournalDigest && receipt.Permit.Equal(r.Measurement.Permit) &&
		receipt.ObservedAt == r.Measurement.ObservedAt && receipt.ObservationDigest == r.Measurement.ObservationDigest
}

func routeStageMeasurementDigest(measurement routeStageMeasurement) (string, error) {
	format, supported := readOnlyStageFormat(measurement.Permit.Target.Stage)
	if !supported || measurement.SchemaVersion != format.version || !validJournalDigest(measurement.ObservationDigest) {
		return "", ErrJournal
	}
	raw, err := json.Marshal(measurement)
	if err != nil {
		return "", ErrJournal
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func routeStageReceiptMatchesPin(proof domain.SignedRouteStageReceipt, assignment domain.RouteStageAssignment, pin domain.RouteStagePin) bool {
	p := proof.Receipt.Permit
	digest, err := proof.Digest()
	return err == nil && digest == pin.ReceiptDigest && p.Target == pin.Identity &&
		p.Assignment == assignment && p.Assignment.Fence == pin.AssignmentFence && p.AttemptFence == pin.AttemptFence
}
