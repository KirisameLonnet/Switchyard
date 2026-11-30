//go:build linux || freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"

	"switchyard/internal/domain"
)

type RouteRecoveryReader func(context.Context) (domain.RouteRecoveryChallenge, error)

func recoveryObservationAuthority(expected domain.RouteRecoveryChallenge, projection []byte, read RouteRecoveryReader,
	key ed25519.PrivateKey, platform string,
) (func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error), error) {
	if read == nil || len(key) != ed25519.PrivateKeySize || expected.Activation.Receipt.Permit.Target.Platform != platform {
		return nil, domain.ErrNodeRecoveryProof
	}
	signer := domain.NodeRecoverySigner{Scope: expected.Activation.Receipt.Permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if expected.Validate(signer) != nil {
		return nil, domain.ErrNodeRecoveryProof
	}
	digest, err := expected.Activation.Digest()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, actual domain.SignedRouteStageReceipt) ([]byte, error) {
		current, err := read(ctx)
		measured, digestErr := actual.Digest()
		if err != nil || digestErr != nil || !current.Equal(expected) || measured != digest {
			return nil, domain.ErrNodeRecoveryProof
		}
		return projection, nil
	}, nil
}

// The caller holds the same journal lock as the native writer, has just
// observed the exact activation, and rechecks the independent challenge.
func persistRouteRecovery(ctx context.Context, journal *nodeJournal, expected domain.RouteRecoveryChallenge,
	sample domain.SignedRouteStageObservation, key ed25519.PrivateKey, read RouteRecoveryReader,
) (domain.SignedRouteRecovery, error) {
	var empty domain.SignedRouteRecovery
	signer := domain.NodeRecoverySigner{Scope: expected.Activation.Receipt.Permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if sample.Verify(signer) != nil || !sample.Observation.Matches(expected.Activation) || sample.Observation.GuardChangeFence != 0 {
		return empty, domain.ErrNodeRecoveryProof
	}
	current, err := read(ctx)
	if err != nil || !current.Equal(expected) {
		return empty, domain.ErrNodeRecoveryProof
	}
	file := "route-recovery-" + expected.Nonce + ".json"
	var previous domain.SignedRouteRecovery
	found, err := journal.readRecord(file, routeStageJournalLimit, &previous)
	if err != nil || found && previous.Verify(expected, signer) != nil {
		return empty, ErrJournal
	}
	if found {
		return previous, nil
	}
	proof, err := domain.SignRouteRecovery(domain.RouteRecoveryMeasurement{Version: domain.RouteRecoveryMeasurementVersion,
		Challenge: expected, ObservedAt: sample.Observation.ObservedAt, ObservationDigest: sample.Observation.ObservationDigest,
		JournalDigest: expected.Activation.Receipt.JournalDigest}, key)
	if err != nil {
		return empty, err
	}
	if err := writeStageArchive(journal, file, proof); err != nil {
		return empty, err
	}
	return proof, nil
}
