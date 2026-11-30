package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const RouteTakeoverChallengeVersion = "switchyard.route-takeover-challenge.v1"
const RouteTakeoverMeasurementVersion = "switchyard.route-takeover-measurement.v1"

// RouteTakeoverChallenge binds a source measurement to one independently
// reserved successor and its exact restored data. Only the native executor
// can attest that it has durably fenced that source before acknowledging it.
type RouteTakeoverChallenge struct {
	Version            string              `json:"schemaVersion"`
	AuthorityID        string              `json:"authorityId"`
	PreviousHeadDigest string              `json:"previousIssuedHeadSha256"`
	PreviousGeneration uint64              `json:"previousGeneration"`
	NextEpoch          string              `json:"nextEpoch"`
	NextGeneration     uint64              `json:"nextGeneration"`
	NextHeadDigest     string              `json:"nextIssuedHeadSha256"`
	IntentRoot         string              `json:"intentRoot"`
	IntentClusterID    uint64              `json:"intentClusterId"`
	PeerKeysDigest     string              `json:"intentServerKeysSha256"`
	ReservationDigest  string              `json:"reservationSha256"`
	StagedIntentDigest string              `json:"stagedIntentSha256"`
	Nonce              string              `json:"nonce"`
	Source             SignedRouteRecovery `json:"source"`
}

func (c RouteTakeoverChallenge) Validate(signer NodeRecoverySigner) error {
	source := c.Source.Measurement.Challenge
	if c.Version != RouteTakeoverChallengeVersion || c.Source.Verify(source, signer) != nil ||
		c.AuthorityID != source.AuthorityID || c.PreviousHeadDigest != source.HeadDigest || c.PreviousGeneration != source.Generation ||
		c.NextGeneration == 0 || c.NextGeneration != c.PreviousGeneration+1 || !validRouteStageText(c.NextEpoch) || c.NextEpoch == source.Epoch ||
		c.IntentRoot != source.IntentRoot || c.IntentClusterID == 0 || c.IntentClusterID == source.IntentClusterID ||
		!proofDigest(c.NextHeadDigest) || c.NextHeadDigest == c.PreviousHeadDigest || !proofDigest(c.PeerKeysDigest) ||
		!proofDigest(c.ReservationDigest) || !proofDigest(c.StagedIntentDigest) || !proofDigest(c.Nonce) {
		return ErrNodeRecoveryProof
	}
	return nil
}

func (c RouteTakeoverChallenge) Equal(other RouteTakeoverChallenge) bool {
	left, err := json.Marshal(c)
	right, otherErr := json.Marshal(other)
	return err == nil && otherErr == nil && string(left) == string(right)
}

type RouteTakeoverMeasurement struct {
	Version           string                 `json:"schemaVersion"`
	Challenge         RouteTakeoverChallenge `json:"challenge"`
	ObservedAt        string                 `json:"observedAt"`
	ObservationDigest string                 `json:"observationSha256"`
	JournalDigest     string                 `json:"journalSha256"`
}

type SignedRouteTakeover struct {
	Measurement RouteTakeoverMeasurement `json:"measurement"`
	Signature   string                   `json:"signature"`
}

func (s SignedRouteTakeover) Digest() (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (m RouteTakeoverMeasurement) signable(signer NodeRecoverySigner) ([]byte, error) {
	source := m.Challenge.Source.Measurement
	if m.Version != RouteTakeoverMeasurementVersion || m.Challenge.Validate(signer) != nil ||
		!routeStageTime(m.ObservedAt).After(routeStageTime(source.ObservedAt)) ||
		m.ObservationDigest != source.ObservationDigest || m.JournalDigest != source.JournalDigest {
		return nil, ErrNodeRecoveryProof
	}
	return json.Marshal(m)
}

func SignRouteTakeover(m RouteTakeoverMeasurement, key ed25519.PrivateKey) (SignedRouteTakeover, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRouteTakeover{}, ErrNodeRecoveryProof
	}
	signer := NodeRecoverySigner{Scope: m.Challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	raw, err := m.signable(signer)
	if err != nil {
		return SignedRouteTakeover{}, err
	}
	return SignedRouteTakeover{Measurement: m, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, raw))}, nil
}

func (s SignedRouteTakeover) Verify(challenge RouteTakeoverChallenge, signer NodeRecoverySigner) error {
	if !s.Measurement.Challenge.Equal(challenge) {
		return ErrNodeRecoveryProof
	}
	raw, err := s.Measurement.signable(signer)
	if err != nil || !verifyRoutedObservationSignature(raw, s.Signature, signer.PublicKey) {
		return ErrNodeRecoveryProof
	}
	return nil
}
