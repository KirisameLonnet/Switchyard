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
	var previous returnStageJournal
	found, err := journal.readRecord(file, routeStageJournalLimit, &previous)
	if err != nil {
		return empty, err
	}
	if found {
		old := previous.Measurement.Permit
		signer := domain.NodeRecoverySigner{Scope: permit.Target.Scope,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if previous.Proof.Verify(old, signer) != nil || !previous.valid() {
			return empty, ErrJournal
		}
		if old.Equal(permit) {
			return previous.Proof, nil
		}
		if old.Target != permit.Target || old.Assignment != permit.Assignment || old.AttemptFence >= permit.AttemptFence {
			return empty, domain.ErrRouteStagePermit
		}
	}
	claimed, err := authorize(ctx)
	if err != nil {
		return empty, err
	}
	artifact, _, err := compiler.VerifyStagedRoutePermit(claimed, permit, time.Now())
	if err != nil {
		return empty, err
	}
	observed, err := observe(ctx, artifact)
	if err != nil {
		return empty, err
	}
	at := time.Now().UTC()
	current, err := authorize(ctx)
	if err != nil || !bytes.Equal(claimed, current) || !permit.ValidAt(time.Now()) {
		return empty, domain.ErrRouteStagePermit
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
