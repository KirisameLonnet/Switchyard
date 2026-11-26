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
)

const routeStageJournalLimit = 256 << 10
const routeStageReturnMeasurementVersion = "switchyard.route-stage-return-checkpoint.v2"

type returnStageMeasurement struct {
	SchemaVersion     string                  `json:"schemaVersion"`
	Permit            domain.RouteStagePermit `json:"permit"`
	ObservedAt        string                  `json:"observedAt"`
	ObservationDigest string                  `json:"observationSha256"`
}

type returnStageJournal struct {
	Measurement returnStageMeasurement         `json:"measurement"`
	Proof       domain.SignedRouteStageReceipt `json:"proof"`
}

// PrepareRouteReturn measures the existing return path without authorizing
// changes to routes or filters. Exact replay uses the fsynced signed result.
func PrepareRouteReturn(ctx context.Context, journalPath string, permit domain.RouteStagePermit, key ed25519.PrivateKey,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (domain.SignedRouteStageReceipt, error) {
	var empty domain.SignedRouteStageReceipt
	if ctx == nil || authorize == nil || observe == nil || len(key) != ed25519.PrivateKeySize ||
		!permit.Valid() || permit.Target.Stage != domain.PrepareReturn {
		return empty, domain.ErrRouteStagePermit
	}
	journal, err := openNodeJournal(journalPath)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	file := "route-return-" + permit.Target.StepID + ".json"
	previous, found, err := readReturnStageJournal(journal, file, permit.Target.Scope, key)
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
	observed, at, err := measureAuthorizedReturn(ctx, permit, now, authorize, observe)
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
	measurement := returnStageMeasurement{SchemaVersion: routeStageReturnMeasurementVersion,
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
	if err := journal.writeRecord(file, routeStageJournalLimit, returnStageJournal{Measurement: measurement, Proof: signed}); err != nil {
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
	var empty domain.SignedRouteStageObservation
	if ctx == nil || authorize == nil || observe == nil || len(key) != ed25519.PrivateKeySize ||
		!permit.Valid() || permit.Target.Stage != domain.PrepareReturn {
		return empty, domain.ErrRouteStageObservation
	}
	journal, err := openNodeJournal(journalPath)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	previous, found, err := readReturnStageJournal(journal, "route-return-"+permit.Target.StepID+".json", permit.Target.Scope, key)
	if err != nil {
		return empty, err
	}
	if !found || !previous.Measurement.Permit.Equal(permit) {
		return empty, domain.ErrRouteStageObservation
	}
	at, _ := time.Parse(time.RFC3339Nano, previous.Measurement.ObservedAt)
	observed, measuredAt, err := measureAuthorizedReturn(ctx, permit, at, func(ctx context.Context) ([]byte, error) {
		return authorize(ctx, previous.Proof)
	}, observe)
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

func readReturnStageJournal(journal *nodeJournal, file string, scope domain.NodeRecoveryScope, key ed25519.PrivateKey) (returnStageJournal, bool, error) {
	var record returnStageJournal
	found, err := journal.readRecord(file, routeStageJournalLimit, &record)
	if err != nil || !found {
		return record, found, err
	}
	signer := domain.NodeRecoverySigner{Scope: scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if record.Proof.Verify(record.Measurement.Permit, signer) != nil || !record.valid() {
		return returnStageJournal{}, false, ErrJournal
	}
	return record, true, nil
}

func measureAuthorizedReturn(ctx context.Context, permit domain.RouteStagePermit, verifiedAt time.Time,
	authorize func(context.Context) ([]byte, error),
	observe func(context.Context, compiler.StagedRouteNodeArtifact) (string, error),
) (string, time.Time, error) {
	claimed, err := authorize(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	artifact, _, err := compiler.VerifyStagedRoutePermit(claimed, permit, verifiedAt)
	if err != nil {
		return "", time.Time{}, err
	}
	observed, err := observe(ctx, artifact)
	if err != nil {
		return "", time.Time{}, err
	}
	at := time.Now().UTC()
	current, err := authorize(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if !bytes.Equal(claimed, current) {
		return "", time.Time{}, domain.ErrRouteStagePermit
	}
	return observed, at, nil
}

func (r returnStageJournal) valid() bool {
	receipt := r.Proof.Receipt
	digest, err := routeStageMeasurementDigest(r.Measurement)
	return err == nil && digest == receipt.JournalDigest && receipt.Permit.Equal(r.Measurement.Permit) &&
		receipt.ObservedAt == r.Measurement.ObservedAt && receipt.ObservationDigest == r.Measurement.ObservationDigest
}

func routeStageMeasurementDigest(measurement returnStageMeasurement) (string, error) {
	if measurement.SchemaVersion != routeStageReturnMeasurementVersion || !validJournalDigest(measurement.ObservationDigest) {
		return "", ErrJournal
	}
	raw, err := json.Marshal(measurement)
	if err != nil {
		return "", ErrJournal
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
